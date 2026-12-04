import React from 'react';

export class TransformedProp extends React.Component {
  state = { caption: this.props.caption.trim() };

  render() {
    return <h2>{this.state.caption}</h2>;
  }
}

export class DestructuredRender extends React.Component {
  state = { caption: this.props.caption };

  render() {
    const { caption } = this.state;
    return <h2>{caption}</h2>;
  }
}

export class AttributeRender extends React.Component {
  state = { caption: this.props.caption };

  render() {
    return <label title={this.state.caption}>Attachment</label>;
  }
}

export class SpreadInitializer extends React.Component {
  state = { caption: this.props.caption, ...this.props.overrides };

  render() {
    return <p>{this.state.caption}</p>;
  }
}
